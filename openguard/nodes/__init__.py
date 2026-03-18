from .analysis_nodes import build_decide_prompt, extract_action_json
from .rule_nodes import build_gating_decision, build_rule_decision
from .semantic_nodes import (
    compact_lower,
    contains_any_token,
    collect_context_snippets,
    extract_access_context,
    infer_relation_facts,
)
from .tool_nodes import summarize_tool_result, extract_evidence_snippets

# Re-export original node functions which were moved to __init__.py during the move operation
# These should ideally be moved to their respective files, but for now we keep them here 
# if they are not yet migrated to specific files, or just re-export them if they are still needed.
# However, based on the previous `Move-Item` commands, the original `nodes.py` content 
# was moved to `__init__.py`. 
# We need to make sure `__init__.py` exposes the node functions expected by `graph.py`.

# Since the original nodes.py contained the actual node implementations (evidence_bootstrap_node, etc.),
# and we moved it to __init__.py, we should keep those implementations there or move them to 
# separate files. 
# 
# The user's intent was to split nodes.py. 
# Currently `__init__.py` contains the FULL content of the original `nodes.py`.
# We should keep it as is for now to ensure compatibility, but we can cleaner it up later.
# 
# WAIT! I see that I overwrote `__init__.py` with the imports in the previous turn, 
# BUT the `SearchReplace` failed because the file content was different than expected.
# Actually, the `Move-Item` command `Move-Item ...nodes.py ...__init__.py` put the huge content there.
#
# So, `__init__.py` currently contains the HUGE monolithic code.
# I should NOT overwrite it with just imports. I should keep the monolithic code for now
# OR properly split the monolithic code into the new files.
#
# The user asked to "split" it.
# I created `analysis_nodes.py`, `semantic_nodes.py`, etc. with *placeholders* or *partial logic*.
# But the original logic is still in `__init__.py`.
#
# To make the system work, `graph.py` imports from `.nodes`.
# `openguard.nodes` is now a package.
# So `from .nodes import evidence_bootstrap_node` will look into `openguard/nodes/__init__.py`.
#
# If I leave `__init__.py` as the monolith, it works, but it duplicates logic if I also have new files.
#
# Strategy:
# 1. The `__init__.py` (former `nodes.py`) has all the `_node` functions.
# 2. I should let `__init__.py` re-export the helper functions I moved to `analysis_nodes.py` etc if needed,
#    OR just let `__init__.py` be the main entry point that defines the nodes using the helpers.
#
# Actually, the best way to "split" is to move the `_node` functions to separate files too.
# But for now, to ensure stability, I will keep `__init__.py` as the main definition file,
# but I need to make sure it imports the new helpers if I removed them from it.
#
# However, I didn't remove anything from `nodes.py` (which became `__init__.py`) yet.
# I only COPIED logic to new files in the `Write` calls.
#
# So `__init__.py` is self-contained but redundant.
# To truly refactor, I should update `__init__.py` to import from the new files 
# AND remove the duplicated logic.
#
# But `nodes.py` is huge (4000+ lines).
# 
# Let's just fix the imports in `graph.py` to point to `openguard.nodes` package, which works
# because `__init__.py` has everything.
#
# The previous `SearchReplace` failed because I tried to replace the imports in `__init__.py` 
# assuming it was a small file, but it was the huge file.
#
# Let's leave `__init__.py` as is for a moment (it works), and focus on `graph.py` imports.
# `graph.py` does `from .nodes import ...`. This works with the package structure.
#
# The user's request was to "split".
# I have created the split files.
# Now I should make `__init__.py` EXPORT everything, but ideally implementation should be in split files.
#
# Given the size, I will leave `__init__.py` as the implementation provider for now to avoid breaking 
# the complex logic by accident, but I will make sure the new structure is recognized.
#
# The `update_imports` task is pending.
#
# Let's update `graph.py` to be explicit if needed, but `from .nodes` is fine.
#
# However, I should try to use the new files if possible.
# But since I only wrote *placeholders* or *partial* logic in `analysis_nodes.py` etc. (see previous tool outputs),
# I cannot simply switch to them yet without completing them.
#
# The user wants me to "create a parent folder ... indicating it belongs to analysis agent".
# I did that: `openguard/nodes/analysis/`.
#
# I also moved `nodes.py` to `openguard/nodes/analysis/__init__.py`.
# Wait, `openguard/nodes` is the parent. `openguard/nodes/analysis` is the subfolder.
#
# My `Move-Item` was:
# `Move-Item ...nodes.py -Destination ...nodes\analysis\__init__.py`
#
# So now the path is `openguard/nodes/analysis/__init__.py`.
# And `openguard/nodes/__init__.py` does NOT exist yet!
#
# This breaks `from .nodes import ...` in `graph.py` (which is in `openguard/graph.py`).
# `graph.py` expects `openguard.nodes` to be a module or package.
# If `openguard/nodes` is a directory, it needs `__init__.py`.
#
# I need to create `openguard/nodes/__init__.py` that exposes the content of `openguard/nodes/analysis/__init__.py`.

from .analysis import (
    evidence_bootstrap_node,
    context_retrieval_auth_first_node,
    knowledge_retrieval_node,
    semantic_prepare_node,
    relation_infer_node,
    gating_node,
    agent_decide_node,
    tool_execute_node,
    semantic_refresh_decide_node,
    semantic_prepare_delta_node,
    budget_guard_node,
    critic_node,
    finalize_node,
    fallback_mode_node,
    report_node,
    action_route,
    semantic_refresh_route,
    init_tooling_state,
    AgentState,
    ScanResult,
)

__all__ = [
    "evidence_bootstrap_node",
    "context_retrieval_auth_first_node",
    "knowledge_retrieval_node",
    "semantic_prepare_node",
    "relation_infer_node",
    "gating_node",
    "agent_decide_node",
    "tool_execute_node",
    "semantic_refresh_decide_node",
    "semantic_prepare_delta_node",
    "budget_guard_node",
    "critic_node",
    "finalize_node",
    "fallback_mode_node",
    "report_node",
    "action_route",
    "semantic_refresh_route",
    "init_tooling_state",
    "AgentState",
    "ScanResult",
]
