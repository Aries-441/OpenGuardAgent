import os
from typing import Dict, Any, List
from pathlib import Path
from openguard.tools.base import OpenGuardTool, ToolContext

class ListDirectoryTool(OpenGuardTool):
    name = "list_directory"
    description = "List files and directories in a given path relative to the project root. Helps in exploring project structure."
    args_schema = {
        "type": "object",
        "properties": {
            "path": {
                "type": "string",
                "description": "Directory path relative to project root. Use '.' for project root."
            },
            "max_depth": {
                "type": "integer",
                "description": "Maximum depth to recurse. Default is 1.",
                "default": 1
            }
        },
        "required": ["path"]
    }

    def _execute(self, arguments: Dict[str, Any]) -> Dict[str, Any]:
        rel_path = arguments.get("path", ".")
        max_depth = arguments.get("max_depth", 1)
        
        target_dir = (self.context.project_root / rel_path).resolve()
        
        # Security check: ensure target_dir is within project_root
        if not str(target_dir).startswith(str(self.context.project_root.resolve())):
            return {"error": "Path is outside of project root."}
            
        if not target_dir.exists() or not target_dir.is_dir():
            return {"error": f"Directory not found: {rel_path}"}
            
        result_paths = []
        start_level = len(target_dir.parts)
        
        for root, dirs, files in os.walk(target_dir):
            level = len(Path(root).parts) - start_level
            if level >= max_depth:
                # Prevent descending further
                dirs.clear()
                continue
                
            # Filter out hidden/build directories to reduce noise
            dirs[:] = [d for d in dirs if not d.startswith('.') and d not in ('target', 'build', 'node_modules', 'venv')]
            
            rel_root = Path(root).relative_to(self.context.project_root)
            if str(rel_root) == ".":
                rel_root_str = ""
            else:
                rel_root_str = str(rel_root) + "/"
                
            for d in dirs:
                result_paths.append(f"{rel_root_str}{d}/")
            for f in files:
                if not f.startswith('.'):
                    result_paths.append(f"{rel_root_str}{f}")
                    
        return {"files": sorted(result_paths)[:100]} # Cap to prevent massive outputs

class ReadFileTool(OpenGuardTool):
    name = "read_file"
    description = "Read the complete content of a configuration file (like pom.xml, build.gradle, or SecurityConfig.java)."
    args_schema = {
        "type": "object",
        "properties": {
            "path": {
                "type": "string",
                "description": "File path relative to project root."
            }
        },
        "required": ["path"]
    }

    def _execute(self, arguments: Dict[str, Any]) -> Dict[str, Any]:
        rel_path = arguments.get("path", "")
        target_file = (self.context.project_root / rel_path).resolve()
        
        if not str(target_file).startswith(str(self.context.project_root.resolve())):
            return {"error": "Path is outside of project root."}
            
        if not target_file.exists() or not target_file.is_file():
            return {"error": f"File not found: {rel_path}"}
            
        try:
            content = target_file.read_text(encoding="utf-8")
            # Truncate if too large (e.g. > 10000 chars) to save LLM context
            if len(content) > 15000:
                content = content[:15000] + "\n...[TRUNCATED due to length]..."
            return {"content": content}
        except UnicodeDecodeError:
            return {"error": "File is binary or not UTF-8 encoded."}

def register_recon_tools(registry: Any) -> None:
    """Helper to register Recon specific tools to a ToolRegistry"""
    registry.register_tool(ListDirectoryTool(context=registry._tool_context))
    registry.register_tool(ReadFileTool(context=registry._tool_context))
