import os
from pathlib import Path
from typing import Dict, List, Optional

class KnowledgeBase:
    def __init__(self, kb_path: Optional[Path] = None):
        if kb_path is None:
            # Default to project_root/knowledge_base
            # Assuming this file is in openguard/knowledge.py, so project root is ../
            current_dir = Path(__file__).parent
            project_root = current_dir.parent
            kb_path = project_root / "knowledge_base"
        
        self.kb_path = kb_path
        self.docs: Dict[str, str] = {}
        self._load_docs()

    def _load_docs(self):
        if not self.kb_path.exists():
            print(f"Knowledge base path not found: {self.kb_path}")
            return

        for file_path in self.kb_path.glob("*.md"):
            try:
                with open(file_path, "r", encoding="utf-8") as f:
                    self.docs[file_path.name] = f.read()
            except Exception as e:
                print(f"Error reading knowledge base file {file_path}: {e}")

    def retrieve(self, context_keywords: List[str]) -> List[str]:
        """
        Retrieve relevant knowledge base documents based on keywords.
        Currently implements a simple keyword matching strategy.
        """
        if not self.docs:
            return []

        relevant_docs = []
        keywords_lower = [k.lower() for k in context_keywords if k]
        
        # Mapping from keywords to specific docs
        # This is a heuristic mapping based on file names or content
        
        for filename, content in self.docs.items():
            content_lower = content.lower()
            filename_lower = filename.lower()
            
            # Direct match: if filename keywords appear in context
            # e.g. "shiro" in context -> Apache_Shiro_Knowledge_Base.md
            score = 0
            if "shiro" in filename_lower and any("shiro" in k for k in keywords_lower):
                score += 10
            if "spring" in filename_lower and "security" in filename_lower and \
               (any("spring" in k for k in keywords_lower) and any("security" in k for k in keywords_lower)):
                 score += 10
            if "interceptor" in filename_lower and any("interceptor" in k for k in keywords_lower):
                score += 10
            
            # Content match: if context keywords appear in document content
            # (Simple occurrence count)
            for k in keywords_lower:
                if len(k) > 3 and k in content_lower: # Avoid short common words
                    score += 1
            
            if score > 0:
                relevant_docs.append((score, filename, content))
        
        # Sort by score desc
        relevant_docs.sort(key=lambda x: x[0], reverse=True)
        
        # Return top 2 docs content formatted
        return [f"--- Knowledge: {fname} ---\n{content[:2000]}\n..." for _, fname, content in relevant_docs[:2]]
